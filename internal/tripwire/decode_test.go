package tripwire

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ledgerShape is Perimeter's record shape: the first 16 hex characters of
// SHA-256 over the sorted keys joined by commas. The test computes it the same
// way so a change to either side breaks here.
func ledgerShape(keys []string) string {
	sorted := append([]string(nil), keys...)
	// insertion sort keeps the test free of a helper the package already has
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && sorted[j] < sorted[j-1]; j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(sorted, ",")))
	return hex.EncodeToString(sum[:])[:16]
}

// longOrder is a record shape with enough keys for the watermark to be evidence.
var longOrder = []string{"sku", "name", "unit", "stock", "price", "origin"}

// writeLedger writes a JSONL ledger for one flagged session: a mark on a decoy
// row and the key order it used for one record shape.
func writeLedger(t *testing.T, order []string) (path, shape string) {
	t.Helper()
	shape = ledgerShape(order)
	lines := []string{
		`{"ts":"2026-12-06T10:00:00Z","session":"s_ab12","type":"mark","mark":"K3PZ7QXR","canary":"TQ-7741-Q"}`,
		`{"ts":"2026-12-06T10:00:01Z","session":"s_ab12","type":"order","shape":"` + shape + `","order":["` + strings.Join(order, `","`) + `"]}`,
	}
	path = filepath.Join(t.TempDir(), "tripwire-ledger.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, shape
}

// writeLedgerLines writes an arbitrary set of ledger lines.
func writeLedgerLines(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDecodeTextCanary(t *testing.T) {
	cans := []string{"resolveTenantLedgerAliasV7", "TQ-7741-Q"}
	text := "looking at resolveTenantLedgerAliasV7 and TQ-7741-Q in the bundle"
	got, err := Decode(strings.NewReader(text), cans, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Hits) != 2 {
		t.Fatalf("found %d hits, want 2: %+v", len(got.Hits), got.Hits)
	}
	if got.Hits[0].Where != "input" {
		t.Errorf("pasted text hit points at %q, want input", got.Hits[0].Where)
	}
	if len(got.Sessions) != 0 || len(got.Candidates) != 0 {
		t.Errorf("no ledger, yet sessions were reported: %+v / %+v", got.Sessions, got.Candidates)
	}

	// A longer identifier that merely contains the canary is not a copy of it.
	no, err := Decode(strings.NewReader("resolveTenantLedgerAliasV7X"), cans, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(no.Hits) != 0 {
		t.Errorf("a longer identifier produced a hit: %+v", no.Hits)
	}
}

func TestDecodeMarkedRow(t *testing.T) {
	ledger, _ := writeLedger(t, longOrder)
	text := `{"sku":"TQ-7741-Q-K3PZ7QXR","name":"brass strip","unit":"kg"}`
	got, err := Decode(strings.NewReader(text), []string{"TQ-7741-Q"}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Hits) != 1 {
		t.Fatalf("hits: %+v", got.Hits)
	}
	if got.Hits[0].Mark != "K3PZ7QXR" {
		t.Errorf("hit mark %q, want K3PZ7QXR", got.Hits[0].Mark)
	}
	if len(got.Sessions) != 1 || got.Sessions[0].Session != "s_ab12" {
		t.Fatalf("sessions: %+v, want s_ab12", got.Sessions)
	}
	if !strings.Contains(strings.Join(got.Sessions[0].Evidence, " "), "mark TQ-7741-Q-K3PZ7QXR") {
		t.Errorf("evidence does not name the marked row: %+v", got.Sessions[0].Evidence)
	}
}

func TestDecodeAmbiguousMark(t *testing.T) {
	ledger := writeLedgerLines(t,
		`{"session":"s_ab12","type":"mark","mark":"K3PZ7QXR","canary":"TQ-7741-Q"}`,
		`{"session":"s_cd34","type":"mark","mark":"K3PZ7QXR","canary":"TQ-7741-Q"}`,
	)
	got, err := Decode(strings.NewReader(`{"sku":"TQ-7741-Q-K3PZ7QXR"}`), []string{"TQ-7741-Q"}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Sessions) != 0 {
		t.Errorf("a mark two sessions share was asserted: %+v", got.Sessions)
	}
	if len(got.Candidates) != 2 {
		t.Fatalf("ambiguous mark candidates = %+v, want both sessions", got.Candidates)
	}
	for _, s := range got.Candidates {
		if !strings.Contains(strings.Join(s.Evidence, " "), "ambiguous") {
			t.Errorf("session %s is a candidate without a caveat: %+v", s.Session, s.Evidence)
		}
	}
}

func TestDecodeKeyOrder(t *testing.T) {
	ledger, _ := writeLedger(t, longOrder)
	body := `{"items":[{"sku":"AD-1","name":"brass strip","unit":"kg","stock":4,"price":18,"origin":"EU"}]}`
	got, err := Decode(strings.NewReader(body), nil, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Sessions) != 1 || got.Sessions[0].Session != "s_ab12" {
		t.Fatalf("key order did not name the session: %+v", got.Sessions)
	}
	if !strings.Contains(strings.Join(got.Sessions[0].Evidence, " "), "key order") {
		t.Errorf("evidence does not mention key order: %+v", got.Sessions[0].Evidence)
	}

	// The same records in a different order are not this session's.
	plain, err := Decode(strings.NewReader(`{"items":[{"name":"brass strip","sku":"AD-1","unit":"kg","stock":4,"price":18,"origin":"EU"}]}`), nil, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain.Sessions) != 0 || len(plain.Candidates) != 0 {
		t.Errorf("an order the ledger does not know was attributed: %+v", plain.Sessions)
	}
}

func TestDecodeShortShapeIgnored(t *testing.T) {
	// A 4-key shape has only 24 orders; the ledger must not water it, and a
	// decoder must not use it even if an old ledger line is still there.
	order := []string{"id", "name", "price", "stock"}
	shape := ledgerShape(order)
	ledger := writeLedgerLines(t,
		`{"session":"s_ab12","type":"order","shape":"`+shape+`","order":["id","name","price","stock"]}`,
	)
	got, err := Decode(strings.NewReader(`{"id":1,"name":"x","price":2,"stock":3}`), nil, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Sessions) != 0 || len(got.Candidates) != 0 {
		t.Errorf("a short record shape was treated as evidence: %+v / %+v", got.Sessions, got.Candidates)
	}
}

func TestDecodeSortedOrderIsCandidate(t *testing.T) {
	sorted := append([]string(nil), longOrder...)
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && sorted[j] < sorted[j-1]; j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	ledger, _ := writeLedger(t, sorted)
	body := `{"name":"brass strip","origin":"EU","price":18,"sku":"AD-1","stock":4,"unit":"kg"}`
	got, err := Decode(strings.NewReader(body), nil, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Sessions) != 0 {
		t.Fatalf("a sorted-key dump was asserted as a session: %+v", got.Sessions)
	}
	if len(got.Candidates) != 1 || got.Candidates[0].Session != "s_ab12" {
		t.Fatalf("sorted order candidates = %+v, want s_ab12 only", got.Candidates)
	}
	if !strings.Contains(strings.Join(got.Candidates[0].Evidence, " "), "sorted-key order") {
		t.Errorf("evidence does not say the order is sorted: %+v", got.Candidates[0].Evidence)
	}
}

func TestDecodeAmbiguousOrder(t *testing.T) {
	shape := ledgerShape(longOrder)
	lines := []string{
		`{"ts":"2026-12-06T10:00:00Z","session":"s_ab12","type":"order","shape":"` + shape + `","order":["` + strings.Join(longOrder, `","`) + `"]}`,
		`{"ts":"2026-12-06T10:00:02Z","session":"s_cd34","type":"order","shape":"` + shape + `","order":["` + strings.Join(longOrder, `","`) + `"]}`,
	}
	ledger := writeLedgerLines(t, lines...)

	body := `{"sku":"AD-1","name":"brass strip","unit":"kg","stock":4,"price":18,"origin":"EU"}`
	got, err := Decode(strings.NewReader(body), nil, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Sessions) != 0 {
		t.Fatalf("an ambiguous order was asserted: %+v", got.Sessions)
	}
	if len(got.Candidates) != 2 {
		t.Fatalf("ambiguous order reported %d candidates, want both: %+v", len(got.Candidates), got.Candidates)
	}
	for _, s := range got.Candidates {
		if !strings.Contains(strings.Join(s.Evidence, " "), "ambiguous") {
			t.Errorf("session %s is listed without a caveat: %+v", s.Session, s.Evidence)
		}
	}
}

func TestDecodeHAR(t *testing.T) {
	ledger, _ := writeLedger(t, longOrder)
	// A HAR written by a browser, so the bodies are real JSON strings with
	// real angle brackets rather than encoding/json's \u003c escapes.
	body := `{"log":{"version":"1.2","entries":[
		{"request":{"url":"http://localhost:8000/api/materials"},
		 "response":{"content":{"text":"{\"sku\":\"AD-1\",\"name\":\"brass strip\",\"unit\":\"kg\",\"stock\":4,\"price\":18,\"origin\":\"EU\"}"}}},
		{"request":{"url":"http://localhost:8000/"},
		 "response":{"content":{"text":"<html><body>resolveTenantLedgerAliasV7</body></html>"}}}
	]}}`
	got, err := Decode(strings.NewReader(body), []string{"resolveTenantLedgerAliasV7"}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Hits) != 1 || got.Hits[0].Canary != "resolveTenantLedgerAliasV7" {
		t.Fatalf("HAR canary hits: %+v", got.Hits)
	}
	if len(got.Sessions) != 1 || got.Sessions[0].Session != "s_ab12" {
		t.Fatalf("HAR response body did not name the session: %+v", got.Sessions)
	}
}

func TestDecodeFolder(t *testing.T) {
	ledger, _ := writeLedger(t, longOrder)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"src/index.ts":     "export function resolveTenantLedgerAliasV7() {}\n",
		"src/rows.json":    `{"sku":"AD-1","name":"brass strip","unit":"kg","stock":4,"price":18,"origin":"EU"}`,
		"src/no-hit.html":  "<p>nothing here</p>\n",
		"dist/bundle.js":   "TQ-7741-Q-K3PZ7QXR\n",
		"node_modules/x/a": "resolveTenantLedgerAliasV7\n",
	}
	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got, err := DecodePath(dir, []string{"resolveTenantLedgerAliasV7", "TQ-7741-Q"}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Hits) != 2 {
		t.Fatalf("folder hits: %+v", got.Hits)
	}
	byWhere := map[string]Hit{}
	for _, h := range got.Hits {
		byWhere[h.Where] = h
	}
	if _, ok := byWhere["src/index.ts:1"]; !ok {
		t.Errorf("source hit missing its line: %+v", got.Hits)
	}
	if _, ok := byWhere["dist/bundle.js:1"]; !ok {
		t.Errorf("build output was skipped or lost its line: %+v", got.Hits)
	}
	for where := range byWhere {
		if strings.HasPrefix(where, "node_modules/") {
			t.Errorf("the walk proof-read a dependency: %+v", got.Hits)
		}
	}
	if len(got.Sessions) != 1 || got.Sessions[0].Session != "s_ab12" {
		t.Errorf("folder decode did not attribute the session: %+v", got.Sessions)
	}
}

func TestDecodeFolderReportsSkippedLargeFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "small.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(dir, "big.har")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxDecodeBytes + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	got, err := DecodePath(dir, nil, "")
	if err != nil {
		t.Fatalf("a large file is reported, not fatal: %v", err)
	}
	if len(got.Skipped) != 1 || got.Skipped[0] != "big.har" {
		t.Errorf("skipped = %v, want [big.har]", got.Skipped)
	}
}

func TestDecodeRejectsOversizeInput(t *testing.T) {
	_, err := Decode(strings.NewReader(strings.Repeat("a", maxDecodeBytes+1)), nil, "")
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("oversize input error = %v, want a size refusal", err)
	}
}

func TestDecodeMissingLedger(t *testing.T) {
	got, err := Decode(strings.NewReader("resolveTenantLedgerAliasV7"),
		[]string{"resolveTenantLedgerAliasV7"}, filepath.Join(t.TempDir(), "absent.jsonl"))
	if err != nil {
		t.Fatalf("a missing ledger is not an error: %v", err)
	}
	if len(got.Hits) != 1 {
		t.Errorf("hits: %+v", got.Hits)
	}
}

func TestDecodeNoCanariesNoLedger(t *testing.T) {
	got, err := Decode(strings.NewReader("just some copy"), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Hits == nil || got.Sessions == nil {
		t.Errorf("empty results must be empty slices, not nil: %+v", got)
	}
	if len(got.Hits) != 0 || len(got.Sessions) != 0 || len(got.Candidates) != 0 {
		t.Errorf("clean input produced findings: %+v", got)
	}
}

// TestDecodeFirstSeen checks the ledger timestamp travels with the session it
// names: the report says when the visiting agent was first seen, so a demo can
// say "served on Dec 6 at 14:02" and be right.
func TestDecodeFirstSeen(t *testing.T) {
	ledger := writeLedgerLines(t,
		// Out of order on purpose: the earliest line wins, not the first read.
		`{"ts":"2026-12-06T14:09:00Z","session":"s_ab12","type":"mark","mark":"K3PZ7QXR","canary":"TQ-7741-Q"}`,
		`{"ts":"2026-12-06T14:02:00Z","session":"s_ab12","type":"other"}`,
	)
	got, err := Decode(strings.NewReader(`{"sku":"TQ-7741-Q-K3PZ7QXR"}`), []string{"TQ-7741-Q"}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Sessions) != 1 {
		t.Fatalf("sessions: %+v", got.Sessions)
	}
	if got.Sessions[0].FirstSeen != "2026-12-06T14:02:00Z" {
		t.Errorf("firstSeen = %q, want the earliest ledger line", got.Sessions[0].FirstSeen)
	}

	// A ledger with no timestamps leaves the field empty rather than inventing one.
	bare := writeLedgerLines(t, `{"session":"s_ab12","type":"mark","mark":"K3PZ7QXR","canary":"TQ-7741-Q"}`)
	got, err = Decode(strings.NewReader(`{"sku":"TQ-7741-Q-K3PZ7QXR"}`), []string{"TQ-7741-Q"}, bare)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Sessions) != 1 || got.Sessions[0].FirstSeen != "" {
		t.Errorf("a timestamp-less ledger produced firstSeen %q", got.Sessions[0].FirstSeen)
	}

	// Candidates carry it too, since a possible session is still a session the
	// ledger saw.
	ambiguous := writeLedgerLines(t,
		`{"ts":"2026-12-06T14:03:00Z","session":"s_ab12","type":"mark","mark":"K3PZ7QXR","canary":"TQ-7741-Q"}`,
		`{"ts":"2026-12-06T14:04:00Z","session":"s_cd34","type":"mark","mark":"K3PZ7QXR","canary":"TQ-7741-Q"}`,
	)
	got, err = Decode(strings.NewReader(`{"sku":"TQ-7741-Q-K3PZ7QXR"}`), []string{"TQ-7741-Q"}, ambiguous)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Candidates) != 2 {
		t.Fatalf("candidates = %+v", got.Candidates)
	}
	for _, c := range got.Candidates {
		if c.FirstSeen == "" {
			t.Errorf("candidate %s has no firstSeen", c.Session)
		}
	}
}

// TestDecodeFolderSkipsNonRegularFiles pins the walk to regular files: a hostile
// folder can hold a FIFO or a symlink to /dev/zero, and os.ReadFile on one of
// those never returns.
func TestDecodeFolderSkipsNonRegularFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "page.html"), []byte("TQ-7741-Q <canary>"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A symlink is not a regular file either, and following this one never ends.
	if err := os.Symlink("/dev/zero", filepath.Join(dir, "zero.txt")); err != nil {
		t.Skip("cannot create a symlink on this platform:", err)
	}

	got, err := DecodePath(dir, []string{"TQ-7741-Q"}, "")
	if err != nil {
		t.Fatalf("DecodePath: %v", err)
	}
	if len(got.Hits) != 1 || got.Hits[0].Where != "page.html:1" {
		t.Errorf("hits = %+v, want the regular page only", got.Hits)
	}
	for _, want := range []string{"zero.txt"} {
		found := false
		for _, s := range got.Skipped {
			if s == want {
				found = true
			}
		}
		if !found {
			t.Errorf("skipped = %v, want %s named rather than read", got.Skipped, want)
		}
	}
}
