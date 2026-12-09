package tripwire

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLedgerPathsListsLocalAndSynced is the desktop-side rule: every gateway has
// its own ledger, and a reader must be given all of them, local first.
func TestLedgerPathsListsLocalAndSynced(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "tripwire-ledger.jsonl")
	if err := os.WriteFile(local, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	synced := filepath.Join(dir, "perimeter", "7")
	if err := os.MkdirAll(synced, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(synced, "ledger.jsonl"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SENTINEL_DATA_DIR", dir)
	t.Setenv("PERIMETER_TRIPWIRE_LEDGER", local)

	paths := LedgerPaths()
	if len(paths) != 2 {
		t.Fatalf("LedgerPaths = %v", paths)
	}
	if paths[0] != local {
		t.Errorf("local ledger is not first: %v", paths)
	}
	if paths[1] != filepath.Join(synced, "ledger.jsonl") {
		t.Errorf("synced ledger = %q", paths[1])
	}
}

// TestDecodeLedgersNamesASessionFromAnyLedger proves the reason for the list: a
// copy served by a remote gateway names its session instead of coming back clean.
func TestDecodeLedgersNamesASessionFromAnyLedger(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "local.jsonl")
	if err := os.WriteFile(local, []byte(`{"ts":"2026-12-09T09:00:00Z","session":"s_local","type":"mark","mark":"AAAA2AAA","canary":"BM-7741-Q"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	remote := filepath.Join(dir, "remote.jsonl")
	if err := os.WriteFile(remote, []byte(`{"ts":"2026-12-09T10:00:00Z","session":"s_remote","type":"mark","mark":"BBBB2BBB","canary":"BM-7741-Q"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	suspect := `{"sku":"BM-7741-Q-BBBB2BBB"}`
	decoded, err := DecodeLedgers(strings.NewReader(suspect), []string{"BM-7741-Q"}, []string{local, remote})
	if err != nil {
		t.Fatalf("DecodeLedgers: %v", err)
	}
	if len(decoded.Sessions) != 1 || decoded.Sessions[0].Session != "s_remote" {
		t.Fatalf("sessions = %+v", decoded.Sessions)
	}
	if origin := decoded.Sessions[0].FirstSeen; origin != "2026-12-09T10:00:00Z" {
		t.Errorf("firstSeen = %q", origin)
	}

	// A copy served through the local gateway still names its own session.
	localCopy, err := DecodeLedgers(strings.NewReader(`{"sku":"BM-7741-Q-AAAA2AAA"}`), []string{"BM-7741-Q"}, []string{local, remote})
	if err != nil {
		t.Fatal(err)
	}
	if len(localCopy.Sessions) != 1 || localCopy.Sessions[0].Session != "s_local" {
		t.Fatalf("local sessions = %+v", localCopy.Sessions)
	}
}
