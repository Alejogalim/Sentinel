package perimeter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// writeSampleLedger writes one of each line type through the real writer.
func writeSampleLedger(t *testing.T, path string) {
	t.Helper()
	l := newMarkLedger(path)
	l.writeOrder(ledgerMeta{IPHash: "h1", UA: "opencode/1", Path: "/api/materials"}, "s_abc", "shape1", []string{"a", "b", "c"})
	l.writeMark(ledgerMeta{IPHash: "h1", UA: "opencode/1", Path: "/api/materials"}, "s_abc", "resolveTenantLedgerAliasV7", "K7QW2ABC", "AD-10222-L")
	l.writeServed(ledgerMeta{IPHash: "h1", UA: "opencode/1", Path: "/api/materials", BodySHA: "deadbeef", Status: 200, Records: 24}, "s_abc")
}

func TestLedgerChainLinksEveryLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	writeSampleLedger(t, path)

	entries, err := tripwire.ReadLedger(path)
	if err != nil {
		t.Fatalf("ReadLedger: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("ledger lines = %d, want 3", len(entries))
	}
	rep := tripwire.VerifyChain(entries)
	if !rep.OK || rep.Chained != 2 || rep.Legacy != 1 {
		t.Fatalf("chain = %+v, want ok with one legacy first line and two links", rep)
	}
	// The served line is the one an evidence pack quotes: it must carry the
	// client, the path and the body digest, not just a session id.
	served := entries[2]
	if served.Type != "served" || served.IPHash != "h1" || served.UA != "opencode/1" ||
		served.Path != "/api/materials" || served.BodySHA != "deadbeef" || served.Status != 200 || served.Records != 24 {
		t.Fatalf("served line = %+v, want client identity and body digest", served)
	}
	// The ledger is append-only, so it must never hold a raw address: retention
	// would have to rewrite a chained line, which is exactly what the chain
	// exists to make impossible.
	for _, e := range entries {
		if e.IP != "" {
			t.Fatalf("line %d carries a raw address (%q); the ledger keeps only the keyed hash", e.Line, e.IP)
		}
	}
	if entries[0].Prev != "" {
		t.Fatalf("first line has prev %q, want empty", entries[0].Prev)
	}
	if entries[1].Prev != entries[0].Hash || entries[2].Prev != entries[1].Hash {
		t.Fatalf("chain links are wrong: %q -> %q -> %q", entries[0].Hash, entries[1].Prev, entries[2].Prev)
	}
}

func TestLedgerTailReadsLongLinesAndResets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	// A served line can embed a large body digest/UA; the old Scanner cap made
	// the whole /ledger endpoint fail permanently.
	huge := strings.Repeat("x", (1<<20)+64)
	body := `{"type":"served"}` + "\n" + `{"type":"served","ua":"` + huge + `"}` + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	l := newMarkLedger(path)

	lines, next, total, reset, err := l.tail(1, 10)
	if err != nil {
		t.Fatalf("tail(1): %v", err)
	}
	if reset || total != 2 || next != 2 || len(lines) != 1 {
		t.Fatalf("tail(1) = %d lines, next %d total %d reset %v", len(lines), next, total, reset)
	}
	if len(lines[0]) < 1<<20 {
		t.Fatalf("long line truncated to %d bytes", len(lines[0]))
	}

	// The desktop's saved offset is past the new file's end: the gateway says so
	// and hands back the file from the start instead of silently skipping it.
	lines, next, total, reset, err = l.tail(9, 10)
	if err != nil {
		t.Fatalf("tail(9): %v", err)
	}
	if !reset || total != 2 || next != 2 || len(lines) != 2 {
		t.Fatalf("tail(9) = %d lines, next %d total %d reset %v, want a reset from 0", len(lines), next, total, reset)
	}
	if !strings.HasPrefix(lines[0], `{"type":"served"}`) {
		t.Fatalf("reset did not start at the first line: %.40q", lines[0])
	}
}

func TestLedgerChainDetectsAnEditedLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	writeSampleLedger(t, path)

	entries, err := tripwire.ReadLedger(path)
	if err != nil {
		t.Fatalf("ReadLedger: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Change the address on the middle line, as someone covering their tracks
	// would. The line's own hash changes, so the next line no longer links.
	edited := replaceOnce(string(raw), `"ip_hash":"h1"`, `"ip_hash":"h2"`)
	if edited == string(raw) {
		t.Fatal("test setup: the client hash was not found in the ledger")
	}
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}

	editedEntries, err := tripwire.ReadLedger(path)
	if err != nil {
		t.Fatalf("ReadLedger after edit: %v", err)
	}
	rep := tripwire.VerifyChain(editedEntries)
	if rep.OK {
		t.Fatal("chain verified after a line was edited; an edited ledger must not pass")
	}
	if len(rep.Problems) == 0 {
		t.Fatal("no problem reported for the edited line")
	}
	_ = entries
}

func TestLedgerServedDedupesIdenticalBodies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	l := newMarkLedger(path)
	meta := ledgerMeta{IP: "127.0.0.1", Path: "/api/materials", BodySHA: "same", Status: 200, Records: 5}
	l.writeServed(meta, "s_abc")
	l.writeServed(meta, "s_abc")
	l.writeServed(ledgerMeta{IP: "127.0.0.1", Path: "/api/materials", BodySHA: "other", Status: 200}, "s_abc")

	entries, err := tripwire.ReadLedger(path)
	if err != nil {
		t.Fatalf("ReadLedger: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("served lines = %d, want 2 (identical body recorded once)", len(entries))
	}
}

// replaceOnce is strings.Replace with n=1, spelled out so the call site reads
// as "the one edit the test makes".
func replaceOnce(s, old, new string) string {
	for i := 0; i+len(old) <= len(s); i++ {
		if s[i:i+len(old)] == old {
			return s[:i] + new + s[i+len(old):]
		}
	}
	return s
}
